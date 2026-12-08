// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD « ancien domaine » avec VRAI Kerberos, VRAI script root, VRAI domaine cible) :
// B5.2 — point de bascule des postes. Le poste s'authentifie par un vrai jeton SPNEGO de son compte machine de l'ancien domaine ; refus sans
// bascule ouverte (route invisible), sans jeton, pour un poste hors vague ou un compte utilisateur ; préparation « juste à temps » par root :
// compte du poste créé dans le domaine cible, mot de passe de jonction à usage unique = hachage NT du domaine, jamais conservé ni journalisé ;
// correspondance ancien SID → nouveau SID pour les seuls utilisateurs repris ; nouvelle demande = nouveau mot de passe ; poste joint protégé ;
// bascule fermée ; vagues avec postes (inventaire de la source, membres uniques, verrou). Sans les prérequis du banc, la partie réelle est ignorée.
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { ADM, ADMPW, code, PY, READER, READPW, ROOT, SambaBench, until } from './helpers/samba-bench'
const PCPW = 'Machine-Passw0rd-1!'

const b = new SambaBench({ port: 3499, name: 'e2e-iter69', prepare: (b) => {
  const { st, ldapmodify, LAB, TMP } = b
  st('ou', 'create', 'OU=Paris,DC=lab,DC=test')
  st('user', 'create', 'eve', 'Passw0rd-eve-1!', '--given-name=Eve', '--surname=Paris', '--userou=OU=Paris')
  const steps: Array<() => { status: number | null; stderr: string }> = [
    () => spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'extra', LAB], { encoding: 'utf8', timeout: 150000 }),
    () => st('user', 'create', 'svc-ddi-http', 'Passw0rd-svc-1!'), () => st('spn', 'add', 'HTTP/ddi.lab.test', 'svc-ddi-http'),
    () => ldapmodify('dn: CN=svc-ddi-http,CN=Users,DC=lab,DC=test\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: 24\n'),
    () => st('user', 'setpassword', 'svc-ddi-http', '--newpassword=Passw0rd-svc-2!'), () => st('user', 'setpassword', 'PC003$', `--newpassword=${PCPW}`),
    () => ldapmodify('dn: CN=PC003,CN=Computers,DC=lab,DC=test\nchangetype: modify\nreplace: operatingSystem\noperatingSystem: Windows 11 Pro\n'),
    () => ldapmodify('dn: CN=PC001,CN=Computers,DC=lab,DC=test\nchangetype: modify\nreplace: operatingSystem\noperatingSystem: Windows 11 Pro\n'),
    () => st('domain', 'exportkeytab', join(TMP, 'http.keytab'), '--principal=HTTP/ddi.lab.test@LAB.TEST')]
  for (const [i, s] of steps.entries()) { const r = s(); if (r.status !== 0) throw new Error(`préparation de l'AD, étape ${i} : ${r.stderr}`) }
  writeFileSync(join(LAB, 'krb5.conf'), '[libdefaults]\n default_realm = LAB.TEST\n dns_lookup_kdc = false\n dns_lookup_realm = false\n rdns = false\n dns_canonicalize_hostname = false\n udp_preference_limit = 1\n[realms]\n LAB.TEST = {\n  kdc = 127.0.0.1:88\n }\n[domain_realm]\n .lab.test = LAB.TEST\n lab.test = LAB.TEST\n')
  writeFileSync(join(TMP, 'mk-token.py'), 'import gssapi, base64\nname = gssapi.Name("HTTP@ddi.lab.test", gssapi.NameType.hostbased_service)\nprint(base64.b64encode(gssapi.SecurityContext(name=name, usage="initiate").step()).decode())\n')
  writeFileSync(join(TMP, 'gss-wrapper'), `#!/bin/sh\nexec ${PY} ${join(ROOT, 'src/rootfs/usr/local/lib/ddibuntu/enroll-gss')}\n`, { mode: 0o755 })
}, env: (b) => ({ DDI_ENROLL_GSS: join(b.TMP, 'gss-wrapper'), DDI_ENROLL_RCACHE: join(b.TMP, 'rcache') }) })
const { admin, viewer, anon, oper, GEN, RUN, SDIR, TDB, TMP, LAB, st, ldapmodify, tval, rootRun, highestUsn, changedSince, rows } = b
const tls = b.tls
beforeAll(async () => {
  await b.start()
}, 420000)
afterAll(async () => { await b.stop() })

const SOURCE = () => ({ urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: b.CA })
const waves = async () => (await admin.get('/api/samba/migration/waves')).json
const acc = (m: any, sam: string) => m.accounts.list.find((a: any) => a.sam === sam)
const krbEnv = (cc: string) => ({ ...process.env, KRB5_CONFIG: join(LAB, 'krb5.conf'), KRB5CCNAME: `FILE:${cc}` })
/** Un jeton SPNEGO frais du compte donné pour le service HTTP/ddi.lab.test (vrai KDC de l'ancien domaine). */
function ticket(principal: string, password: string): string {
  const cc = join(TMP, `cc-${Math.random().toString(36).slice(2)}`)
  const k = spawnSync('kinit', [principal], { input: password + '\n', encoding: 'utf8', env: krbEnv(cc) })
  if (k.status !== 0) throw new Error(`kinit ${principal} : ${k.stderr}`)
  const t = spawnSync(PY, [join(TMP, 'mk-token.py')], { encoding: 'utf8', env: krbEnv(cc) })
  if (t.status !== 0) throw new Error(`jeton : ${t.stderr}`)
  rmSync(cc, { force: true })
  return t.stdout.trim()
}
const machine = async (token: string | null, body: unknown = { profiles: [] }) => {
  const r = await fetch(b.base + '/api/migrate/v1/machine', { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Negotiate ${token}` } : {}) }, body: JSON.stringify(body) })
  const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* texte */ }
  return { status: r.status, json, text, headers: r.headers }
}
/** Pendant que la console attend root : traite la demande de préparation dès qu'elle est déposée. */
async function machineWithRoot(token: string, body: unknown) {
  const p = machine(token, body)
  const t0 = Date.now()
  while (Date.now() - t0 < 30000 && !existsSync(join(GEN, '.samba-request'))) await new Promise((r) => setTimeout(r, 100))
  if (existsSync(join(GEN, '.samba-request'))) { const r = rootRun(); expect(r.status, r.stdout + r.stderr).toBe(0) }
  return p
}
const sidOf = (sam: string) => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', 'DC=lab,DC=test', `(sAMAccountName=${sam})`, 'objectSid'], { encoding: 'utf8', env: tls }).stdout
  .match(/objectSid:: (\S+)/)?.[1]
const sidText = (b64: string) => { const b = Buffer.from(b64, 'base64'); let a = 0; for (let i = 2; i < 8; i++) a = a * 256 + b[i]!; const subs = []; for (let i = 0; i < b[1]!; i++) subs.push(b.readUInt32LE(8 + 4 * i)); return `S-1-${a}-${subs.join('-')}` }
const ntMatches = b.ntMatches
let wave = '', otp1 = '', aliceOld = '', aliceNew = ''
const real = () => b.ready()

describe('vagues avec postes', () => {
  it('reprise, comptes et postes Windows de la source (serveurs et autres systèmes écartés)', async (ctx) => {
    if (!real()) return ctx.skip()
    await b.importAll()
    const m = await waves()
    expect(m.computers.map((x: any) => x.sam).sort()).toEqual(['PC001', 'PC003'])
    expect(m.bascule).toMatchObject({ keytab: false, directory: false })
    aliceNew = acc(m, 'alice').sid
    expect(aliceNew).toMatch(/^S-1-5-21-/)
  })
  it('création : postes connus et uniques ; ouverture : prérequis keytab, annuaire, confirmation', async (ctx) => {
    if (!real()) return ctx.skip()
    const m = await waves(), pc = (s: string) => m.computers.find((x: any) => x.sam === s).id
    code(await admin.post('/api/samba/migration/waves', { name: 'X', users: [], computers: ['f'.repeat(32)] }), 409, 'samba_wave_unknown_computer')
    code(await admin.post('/api/samba/migration/waves', { name: 'X', users: [], computers: [] }), 400, 'validation')
    const r = await admin.post('/api/samba/migration/waves', { name: 'Postes', users: [acc(m, 'alice').id], computers: [pc('PC003')] }); expect(r.status, r.text).toBe(200); wave = r.json.id
    code(await admin.post('/api/samba/migration/waves', { name: 'Autre', users: [], computers: [pc('PC003')] }), 409, 'samba_wave_computer_taken')
    code(await admin.post(`/api/samba/migration/waves/${wave}/computers/open`, { confirm: 'Postes' }), 409, 'samba_bascule_no_keytab')
    expect((await admin.put('/api/enroll/keytab', { keytab: readFileSync(join(TMP, 'http.keytab')).toString('base64') })).status).toBe(200)
    code(await admin.post(`/api/samba/migration/waves/${wave}/computers/open`, { confirm: 'Postes' }), 409, 'samba_bascule_no_directory')
    expect((await admin.put('/api/radius/directory', { urls: ['ldaps://dc1.lab.test'], baseDn: 'DC=lab,DC=test', bindDn: 'svc-radius@lab.test', bindPassword: READPW, tlsRejectUnauthorized: true, caPem: b.CA })).status).toBe(200)
    code(await admin.post(`/api/samba/migration/waves/${wave}/computers/open`, { confirm: 'postes' }), 400, 'samba_confirm_mismatch')
  })
})

describe('point de bascule (vrai Kerberos de l\'ancien domaine)', () => {
  it('aucune bascule ouverte : route invisible', async (ctx) => {
    if (!real()) return ctx.skip()
    expect((await machine(ticket('PC003$@LAB.TEST', PCPW))).status).toBe(404)
  })
  it('bascule ouverte ; sans jeton : Negotiate demandé ; compte utilisateur, poste hors vague : refus', async (ctx) => {
    if (!real()) return ctx.skip()
    expect((await admin.post(`/api/samba/migration/waves/${wave}/computers/open`, { confirm: 'Postes' })).status).toBe(200)
    const n = await machine(null); expect(n.status).toBe(401); expect(n.headers.get('www-authenticate')).toBe('Negotiate')
    code(await machine(ticket('alice@LAB.TEST', 'Passw0rd-alice-1!')), 403, 'migrate_not_machine')
    st('user', 'setpassword', 'PC001$', '--newpassword=Machine-Passw0rd-2!')
    code(await machine(ticket('PC001$@LAB.TEST', 'Machine-Passw0rd-2!')), 403, 'migrate_not_in_wave')
    code(await machine(ticket('PC003$@LAB.TEST', PCPW), { profiles: ['pas-un-sid'] }), 400, 'validation')
  })
  it('préparation juste à temps : compte du poste créé, mot de passe de jonction = hachage NT ; profils des seuls utilisateurs repris', async (ctx) => {
    if (!real()) return ctx.skip()
    aliceOld = sidText(sidOf('alice')!)
    const adm = sidText(sidOf('Administrator')!)
    const r = await machineWithRoot(ticket('PC003$@LAB.TEST', PCPW), { profiles: [aliceOld, adm, 'S-1-5-21-1-2-3-4001'] })
    expect(r.status, r.text).toBe(200)
    expect(r.headers.get('cache-control')).toBe('no-store')
    expect(r.json).toMatchObject({ realm: 'new.example.test', netbios: 'NEWDOM', computer: 'PC003', dn: 'CN=PC003,CN=Computers,DC=new,DC=example,DC=test', profiles: [{ old: aliceOld, new: aliceNew, sam: 'alice' }] })
    otp1 = r.json.password
    expect(otp1).toMatch(/^[A-Za-z0-9]{32}$/)
    expect(ntMatches('PC003$', otp1)).toBe('yes')
    expect(tval('(sAMAccountName=PC003$)', 'userAccountControl')).toEqual(['4096'])
    expect(tval('(sAMAccountName=PC003$)', 'dNSHostName')).toEqual(['pc003.new.example.test'])
  })
  it('mot de passe de jonction jamais conservé ni journalisé ; demande auditée', async (ctx) => {
    if (!real()) return ctx.skip()
    const files = ['samba-waves.json', 'samba-import-computers.json'].map((f) => readFileSync(join(GEN, f), 'utf8')).join('') + readFileSync(join(RUN, 'samba-computers.json'), 'utf8') + readFileSync(join(RUN, 'samba-result.json'), 'utf8')
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + b.log() + files + JSON.stringify(await waves())
    expect(all).not.toContain(otp1)
    expect(existsSync(join(GEN, 'samba-in'))).toBe(false)
    const a = await rows("select entity_id, detail from audit_log where action = 'migrate.staged'")
    expect(a).toHaveLength(1); expect(a[0]).toMatchObject({ entity_id: 'PC003$', detail: { wave: 'Postes', created: true, profiles: 1, asked: 3 } })
    const w = (await waves()).waves.find((x: any) => x.id === wave)
    expect(w.computers[0]).toMatchObject({ sam: 'PC003', contacts: 1, profiles: 1, error: null })
  })
  it('nouvelle demande avant jonction : nouveau mot de passe, l\'ancien ne vaut plus ; poste joint protégé', async (ctx) => {
    if (!real()) return ctx.skip()
    const r = await machineWithRoot(ticket('PC003$@LAB.TEST', PCPW), { profiles: [] })
    expect(r.status, r.text).toBe(200)
    expect(r.json.password).not.toBe(otp1); expect(ntMatches('PC003$', r.json.password)).toBe('yes'); expect(ntMatches('PC003$', otp1)).toBe('no')
    // le poste rejoint et change son mot de passe (simulé dans la base locale, comme root)
    spawnSync('samba-tool', ['user', 'setpassword', 'PC003$', '--newpassword=Mdp-Machine-Change-Par-Le-Poste-1', '-H', TDB], { encoding: 'utf8' })
    code(await machineWithRoot(ticket('PC003$@LAB.TEST', PCPW), { profiles: [] }), 409, 'migrate_already_joined')
    expect(ntMatches('PC003$', 'Mdp-Machine-Change-Par-Le-Poste-1')).toBe('yes')
    expect((await admin.post('/api/samba/migration/computers/refresh', {})).status).toBe(200); rootRun()
    const w = (await waves()).waves.find((x: any) => x.id === wave)
    expect(w.computers[0]).toMatchObject({ joined: true, error: 'migrate_already_joined' })
    expect(w.computerCounts).toMatchObject({ total: 1, contacted: 1, staged: 1, joined: 1 })
  })
  it('vague à bascule ouverte verrouillée ; fermeture : plus aucune préparation', async (ctx) => {
    if (!real()) return ctx.skip()
    const m = await waves()
    code(await admin.put(`/api/samba/migration/waves/${wave}`, { name: 'Postes', users: [acc(m, 'alice').id], computers: [] }), 409, 'samba_wave_active')
    code(await admin.delete(`/api/samba/migration/waves/${wave}`), 409, 'samba_wave_active')
    expect((await admin.post(`/api/samba/migration/waves/${wave}/computers/close`, {})).status).toBe(200)
    expect((await machine(ticket('PC003$@LAB.TEST', PCPW))).status).toBe(404)
    const acts = (await rows("select action from audit_log where action like 'samba_bascule_%'")).map((x: any) => x.action)
    expect(acts).toEqual(expect.arrayContaining(['samba_bascule_open', 'samba_bascule_close']))
  })
  it('codes d\'erreur traduits', async () => {
    for (const lang of ['fr', 'en']) {
      const msgs = readFileSync(join(__dirname, `../app/i18n/${lang}.ts`), 'utf8')
      for (const c of ['samba_wave_unknown_computer', 'samba_wave_computer_taken', 'samba_bascule_no_keytab', 'samba_bascule_no_directory', 'samba_bascule_no_accounts', 'migrate_not_in_wave', 'migrate_already_joined',
        'migrate_conflict', 'migrate_stage_failed', 'migrate_busy_retry', 'migrate_not_machine', 'migrate_account_unusable']) expect(msgs, `${lang} ${c}`).toContain(`"err.${c}"`)
    }
  })
})
