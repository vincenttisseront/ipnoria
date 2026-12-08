// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD source en LDAPS, VRAI script root et VRAI domaine cible) : B5.0 — reprise
// de l'annuaire. Droits ; refus sans domaine sur le nœud, sans source, avec un mauvais mot de passe (rien n'est déposé) ; aperçu : plan lu dans
// la source (sans écriture : uSN inchangé), gardé sur le nœud et déposé à l'identique, calculé par root SANS écrire dans la cible ;
// application refusée pour une autre empreinte, acceptée pour celle de l'aperçu (comptes créés désactivés, UPN dans le domaine cible, OU,
// groupes imbriqués), puis refusée une seconde fois (aperçu consommé) ; rejeu après une modification de la source (seul l'écart est appliqué) ;
// conflits réels avec les groupes du domaine cible ; mot de passe du compte de lecture jamais conservé. Sans les prérequis de
// tests/samba-lab.sh (root, samba, ldap-utils, hôte dc1.lab.test), la partie « vrai AD » est ignorée.
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { ADM, ADMPW, code, PY, READER, READPW, ROOT, SambaBench, until } from './helpers/samba-bench'

const b = new SambaBench({ port: 3497, name: 'e2e-iter67', prepare: (b) => {
  const { st, ldapmodify, LAB, TMP } = b
  st('ou', 'create', 'OU=Paris,DC=lab,DC=test')
  st('user', 'create', 'eve', 'Passw0rd-eve-1!', '--given-name=Eve', '--surname=Paris', '--userou=OU=Paris')
  ldapmodify('dn: CN=alice Test,CN=Users,DC=lab,DC=test\nchangetype: modify\nreplace: title\ntitle: Comptable\n')
} })
const { admin, viewer, anon, oper, GEN, RUN, SDIR, TDB, TMP, LAB, st, ldapmodify, tval, rootRun, highestUsn, changedSince, rows } = b
const tls = b.tls
beforeAll(async () => {
  await b.start()
}, 420000)
afterAll(async () => { await b.stop() })

const mig = async () => (await admin.get('/api/samba/migration')).json
const SOURCE = () => ({ urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: b.CA })
let sha = ''

describe('droits et préalables', () => {
  it('réservé à l\'administrateur', async () => {
    for (const cl of [viewer, oper]) {
      code(await cl.post('/api/samba/migration/import/preview', { password: 'x' }), 403, 'forbidden')
      code(await cl.post('/api/samba/migration/import/apply', { sha256: 'a'.repeat(64) }), 403, 'forbidden')
    }
    expect((await anon.post('/api/samba/migration/import/preview', { password: 'x' })).status).toBe(401)
  })
  it('validation des corps', async () => {
    code(await admin.post('/api/samba/migration/import/preview', { password: 'x', autre: 1 }), 400, 'validation')
    code(await admin.post('/api/samba/migration/import/apply', { sha256: 'pas-une-empreinte' }), 400, 'validation')
  })
  it('sans domaine sur ce nœud : refus', async () => {
    code(await admin.post('/api/samba/migration/import/preview', { password: READPW }), 409, 'samba_not_provisioned')
    expect((await mig()).import.provisioned).toBe(false)
  })
  it('domaine publié par root ; sans source : refus', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    rootRun('status')
    expect((await mig()).import).toMatchObject({ provisioned: true, realm: 'new.example.test', plan: null, result: null })
    code(await admin.post('/api/samba/migration/import/preview', { password: READPW }), 409, 'samba_migration_no_source')
  })
  it('mauvais mot de passe : refus, rien n\'est déposé', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    expect((await admin.put('/api/samba/migration/source', SOURCE())).status).toBe(200)
    code(await admin.post('/api/samba/migration/import/preview', { password: 'mauvais' }), 502, 'samba_migration_service_bind')
    expect(existsSync(join(GEN, '.samba-request'))).toBe(false)
    expect(existsSync(join(GEN, 'samba-import-plan.json'))).toBe(false)
  })
})

describe('aperçu puis application (vrai AD source, vrai root, vrai domaine cible)', () => {
  it('aperçu : plan lu sans écrire dans la source, gardé et déposé à l\'identique', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const usn = highestUsn()
    const r = await admin.post('/api/samba/migration/import/preview', { password: READPW })
    expect(r.status, r.text).toBe(200)
    sha = r.json.plan.sha256
    expect(r.json.plan.stats).toMatchObject({ ous: 1, users: 5, excluded: { disabled: 1 } })   // alice, carol, dave, svc-radius, eve ; bob est désactivé
    // aucune écriture d'Ipnoria ; seul l'annuaire lui-même peut noter la connexion du compte de lecture (lastLogonTimestamp, au plus une fois
    // tous les 14 jours environ : vu au labo à la première liaison réussie)
    expect(changedSince(usn!).filter((dn) => dn !== 'CN=svc-radius Test,CN=Users,DC=lab,DC=test')).toEqual([])
    const stored = readFileSync(join(GEN, 'samba-import-plan.json'), 'utf8')
    expect(readFileSync(join(GEN, 'samba-in/plan.json'), 'utf8')).toBe(stored)
    expect(statSync(join(GEN, 'samba-import-plan.json')).mode & 0o777).toBe(0o640)
    expect(JSON.parse(readFileSync(join(GEN, 'samba-in/import.json'), 'utf8'))).toEqual({ mode: 'preview' })
    expect(stored).not.toContain(READPW)
    code(await admin.post('/api/samba/migration/import/preview', { password: READPW }), 409, 'samba_busy')   // demande pas encore traitée
  })
  it('root : aperçu calculé sans rien écrire dans le domaine cible', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    rootRun()
    const m = await mig()
    expect(m.import.result).toMatchObject({ mode: 'preview', ok: true, sha256: sha, source: 'lab.test', target: 'new.example.test' })
    expect(m.import.result.counts.create).toMatchObject({ ou: 1, user: 5 })
    expect(m.import.result.counts.create.group).toBeGreaterThanOrEqual(4)
    expect(m.import.result.counts.conflict?.group ?? 0).toBeGreaterThanOrEqual(1)            // DnsAdmins, DnsUpdateProxy : déjà dans le domaine cible
    expect(tval('(sAMAccountName=alice)', 'dn')).toEqual([])
  })
  it('application : autre empreinte refusée, puis celle de l\'aperçu', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    code(await admin.post('/api/samba/migration/import/apply', { sha256: 'f'.repeat(64) }), 409, 'samba_import_stale')
    expect((await admin.post('/api/samba/migration/import/apply', { sha256: sha })).status).toBe(200)
    expect(JSON.parse(readFileSync(join(GEN, 'samba-in/import.json'), 'utf8'))).toEqual({ mode: 'apply', sha256: sha })
    rootRun()
    const m = await mig()
    expect(m.import.result, JSON.stringify(m.import.result)).toMatchObject({ mode: 'apply', ok: true })
    expect(tval('(sAMAccountName=alice)', 'userAccountControl')).toEqual(['514'])
    expect(tval('(sAMAccountName=alice)', 'pwdLastSet')).toEqual(['0'])
    expect(tval('(sAMAccountName=alice)', 'userPrincipalName')).toEqual(['alice@new.example.test'])
    expect(tval('(sAMAccountName=alice)', 'title')).toEqual(['Comptable'])
    expect(tval('(sAMAccountName=eve)', 'dn')).toEqual(['CN=Eve Paris,OU=Paris,DC=new,DC=example,DC=test'])
    expect(tval('(sAMAccountName=grp-wifi-it)', 'member').sort()).toEqual(['CN=alice Test,CN=Users,DC=new,DC=example,DC=test', 'CN=dave Test,CN=Users,DC=new,DC=example,DC=test'])
    expect(tval('(sAMAccountName=grp-wifi)', 'member')).toEqual(['CN=grp-wifi-it,CN=Users,DC=new,DC=example,DC=test'])   // PC001$ n'est pas repris
    expect(tval('(sAMAccountName=bob)', 'dn')).toEqual([])
    code(await admin.post('/api/samba/migration/import/apply', { sha256: sha }), 409, 'samba_import_stale')   // aperçu consommé
  })
  it('rejeu après une modification de la source : seul l\'écart est appliqué', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    ldapmodify('dn: CN=alice Test,CN=Users,DC=lab,DC=test\nchangetype: modify\nreplace: title\ntitle: Cheffe comptable\n')
    const r = await admin.post('/api/samba/migration/import/preview', { password: READPW })
    expect(r.status, r.text).toBe(200)
    rootRun()
    const res = (await mig()).import.result
    expect(res.counts.create ?? {}).toEqual({})
    expect(res.counts.update).toEqual({ user: 1 })
    expect((await admin.post('/api/samba/migration/import/apply', { sha256: r.json.plan.sha256 })).status).toBe(200)
    rootRun()
    expect(tval('(sAMAccountName=alice)', 'title')).toEqual(['Cheffe comptable'])
    expect(tval('(sAMAccountName=alice)', 'userAccountControl')).toEqual(['514'])
  })
  it('comptes désactivés dans la source repris sur demande', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const r = await admin.post('/api/samba/migration/import/preview', { password: READPW, includeDisabled: true })
    expect(r.status, r.text).toBe(200)
    expect(r.json.plan.stats.usersDisabledInSource).toBe(1)
    rootRun()
    expect((await mig()).import.result.counts.create).toEqual({ user: 1 })
  })
  it('mot de passe du compte de lecture jamais conservé ; actions auditées', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + b.log()
      + readFileSync(join(GEN, 'samba-import-plan.json'), 'utf8') + readFileSync(join(RUN, 'samba-import.json'), 'utf8')
    expect(all).not.toContain(READPW)
    const acts = (await rows("select action from audit_log where action like 'samba_import_%'")).map((x: any) => x.action)
    expect(acts.filter((a: string) => a === 'samba_import_preview').length).toBeGreaterThanOrEqual(3)
    expect(acts).toContain('samba_import_apply')
  })
  it('codes d\'erreur traduits', async () => {
    for (const lang of ['fr', 'en']) {
      const msgs = readFileSync(join(__dirname, `../app/i18n/${lang}.ts`), 'utf8')
      for (const c of ['samba_import_stale', 'samba_import_too_large', 'samba_not_provisioned', 'samba_migration_service_bind']) expect(msgs, `${lang} ${c}`).toContain(`"err.${c}"`)
    }
  })
})
