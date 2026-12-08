// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD source, VRAI script root, VRAI domaine cible, faux serveur SMTP STARTTLS
// au certificat VÉRIFIÉ) : B5.1 — vagues d'activation, mot de passe temporaire envoyé par courriel. Comptes repris listés ; vagues (nom et
// membres uniques, membres inconnus refusés) ; prérequis : serveur d'envoi réglé, chiffré, certificat vérifié, adresse pour chaque membre ;
// confirmation par le nom ; activation : root pose le mot de passe (le hachage NT de la base est celui du mot de passe REÇU par courriel), compte
// actif, à changer ; un courriel par membre, rien pour les autres ; mots de passe absents de la base, de l'audit, du journal et des fichiers ;
// vague active non modifiable ; renvoi (nouveau mot de passe, l'ancien ne vaut plus) ; échec d'envoi signalé, compte actif, renvoi possible ;
// désactivation (retour arrière) puis suppression. Sans les prérequis de tests/samba-lab.sh, la partie réelle est ignorée.
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { ADM, ADMPW, code, PY, READER, READPW, ROOT, SambaBench, until } from './helpers/samba-bench'
import { decode, selfSigned, startFakeSmtp, subjectOf } from './helpers/fake-smtp'
let smtp: Awaited<ReturnType<typeof startFakeSmtp>>, smtpBad: Awaited<ReturnType<typeof startFakeSmtp>>

const b = new SambaBench({ port: 3498, name: 'e2e-iter68', prepare: (b) => {
  const { st, ldapmodify, LAB, TMP } = b
  st('ou', 'create', 'OU=Paris,DC=lab,DC=test')
  st('user', 'create', 'eve', 'Passw0rd-eve-1!', '--given-name=Eve', '--surname=Paris', '--userou=OU=Paris')
  for (const [cn, mail] of [['alice Test,CN=Users', 'alice@corp.example.test'], ['dave Test,CN=Users', 'dave@corp.example.test'], ['Eve Paris,OU=Paris', 'eve@corp.example.test']])
    ldapmodify(`dn: CN=${cn},DC=lab,DC=test\nchangetype: modify\nreplace: mail\nmail: ${mail}\n`)
  ldapmodify('dn: CN=carol Test,CN=Users,DC=lab,DC=test\nchangetype: modify\ndelete: mail\n')   // carol : aucune adresse (prérequis non rempli)
}, env: (b) => ({ NODE_EXTRA_CA_CERTS: join(b.TMP, 'smtp-ca.pem') }) })
const { admin, viewer, anon, oper, GEN, RUN, SDIR, TDB, TMP, LAB, st, ldapmodify, tval, rootRun, highestUsn, changedSince, rows } = b
const tls = b.tls
beforeAll(async () => {
  const auth = { user: 'robot', pass: 'Mot-de-passe-SMTP-42' }
  smtp = await startFakeSmtp({ starttls: true, auth }); smtpBad = await startFakeSmtp({ starttls: true, auth, refuseRcpt: 'eve@corp.example.test' })
  writeFileSync(join(b.TMP, 'smtp-ca.pem'), selfSigned().cert)
  await b.start()
}, 420000)
afterAll(async () => { await smtp?.close(); await smtpBad?.close(); await b.stop() })

const SOURCE = () => ({ urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: b.CA })
const cfgBody = (email: Record<string, unknown>) => ({ minSeverity: 'warning', repeatHours: 0, lang: 'fr',
  thresholds: { diskWarn: 85, diskCrit: 95, certWarnDays: 30, certCritDays: 7, lagMiB: 64, backupMaxAgeHours: 0, subnetWarn: 90, subnetCrit: 98 },
  webhook: { enabled: false, url: '' }, email: { enabled: false, host: '', port: 587, security: 'starttls', verifyCert: true, user: '', from: '', to: [], ...email } })
const SMTP = (port: number, o: Record<string, unknown> = {}) => cfgBody({ host: 'localhost', port, security: 'starttls', verifyCert: true, user: 'robot', password: 'Mot-de-passe-SMTP-42', from: 'it@corp.example.test', ...o })
const waves = async () => (await admin.get('/api/samba/migration/waves')).json
const acc = (m: any, sam: string) => m.accounts.list.find((a: any) => a.sam === sam)
/** Attend le dépôt de la console, le lit (mots de passe déposés pour root), puis fait traiter la demande par root. */
async function rootAfterDeposit(): Promise<any> {
  await until(async () => existsSync(join(GEN, '.samba-request')), 20000)
  const f = join(GEN, 'samba-in/accounts.json'), dep = existsSync(f) ? { mode: statSync(f).mode & 0o777, body: JSON.parse(readFileSync(f, 'utf8')) } : null
  const r = rootRun(); expect(r.status, r.stdout + r.stderr).toBe(0)
  return dep
}
const jobDone = async () => { await until(async () => ['done', 'failed'].includes((await waves()).job?.phase), 60000); return (await waves()).job }
const ntMatches = b.ntMatches
const pwIn = (m: any) => /Mot de passe temporaire : (\S+)/.exec(decode(m).body)?.[1] ?? ''
let pilote = '', pwAlice = '', pwDave = ''

describe('droits', () => {
  it('réservé à l\'administrateur', async () => {
    for (const cl of [viewer, oper]) {
      code(await cl.get('/api/samba/migration/waves'), 403, 'forbidden')
      code(await cl.post('/api/samba/migration/waves', { name: 'x', users: ['a'.repeat(32)] }), 403, 'forbidden')
      code(await cl.post(`/api/samba/migration/waves/x/activate`, { confirm: 'x' }), 403, 'forbidden')
    }
    expect((await anon.get('/api/samba/migration/waves')).status).toBe(401)
  })
})

describe('vagues (vrai AD source, vrai root, vrai domaine cible, faux SMTP)', () => {
  it('reprise puis comptes repris listés, tous désactivés', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    await b.importAll()
    const m = await waves()
    expect(m.accounts.list.map((a: any) => a.sam).sort()).toEqual(['alice', 'carol', 'dave', 'eve', 'svc-radius'])
    expect(m.accounts.list.every((a: any) => !a.enabled && a.mustChange)).toBe(true)
    expect(acc(m, 'alice').mail).toBe('alice@corp.example.test'); expect(acc(m, 'carol').mail).toBe('')
  })
  it('création : membres connus, nom et membres uniques', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const m = await waves(), id = (s: string) => acc(m, s).id
    code(await admin.post('/api/samba/migration/waves', { name: 'X', users: ['f'.repeat(32)] }), 409, 'samba_wave_unknown_user')
    const r = await admin.post('/api/samba/migration/waves', { name: 'Pilote', users: [id('alice'), id('carol')] }); expect(r.status, r.text).toBe(200); pilote = r.json.id
    code(await admin.post('/api/samba/migration/waves', { name: 'pilote', users: [id('dave')] }), 409, 'samba_wave_name_taken')
    code(await admin.post('/api/samba/migration/waves', { name: 'Autre', users: [id('alice')] }), 409, 'samba_wave_user_taken')
    code(await admin.post('/api/samba/migration/waves', { name: 'Autre', users: [id('dave'), id('dave')] }), 409, 'samba_wave_unknown_user')
  })
  it('prérequis : serveur d\'envoi réglé, chiffré, au certificat vérifié ; adresse pour chaque membre ; confirmation par le nom', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const go = () => admin.post(`/api/samba/migration/waves/${pilote}/activate`, { confirm: 'Pilote' })
    code(await go(), 409, 'samba_wave_smtp_missing')
    expect((await admin.put('/api/alerts/config', SMTP(smtp.port, { security: 'none', user: '', password: '' }))).status).toBe(200); code(await go(), 409, 'samba_wave_smtp_unencrypted')
    expect((await admin.put('/api/alerts/config', SMTP(smtp.port, { verifyCert: false }))).status).toBe(200); code(await go(), 409, 'samba_wave_smtp_unverified')
    expect((await admin.put('/api/alerts/config', SMTP(smtp.port))).status).toBe(200)
    expect((await waves()).smtp).toEqual({ ok: true })
    const r = await go(); code(r, 409, 'samba_wave_mail_missing'); expect(r.json.data).toMatchObject({ users: ['carol'], count: 1 })
    const m = await waves()
    expect((await admin.put(`/api/samba/migration/waves/${pilote}`, { name: 'Pilote', users: [acc(m, 'alice').id, acc(m, 'dave').id] })).status).toBe(200)
    code(await admin.post(`/api/samba/migration/waves/${pilote}/activate`, { confirm: 'pilote' }), 400, 'samba_confirm_mismatch')
    expect(existsSync(join(GEN, '.samba-request'))).toBe(false)
  })
  it('activation : mot de passe posé par root = mot de passe reçu ; comptes actifs, à changer ; un courriel par membre', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    expect((await admin.post(`/api/samba/migration/waves/${pilote}/activate`, { confirm: 'Pilote' })).status).toBe(200)
    code(await admin.post('/api/samba/migration/accounts/refresh', {}), 409, 'samba_busy')
    const dep = await rootAfterDeposit()
    expect(dep.mode).toBe(0o600)
    expect(dep.body.users).toHaveLength(2)
    const j = await jobDone()
    expect(j).toMatchObject({ kind: 'activate', phase: 'done', total: 2, sent: 2, failed: 0 })
    expect(smtp.mails.map((x) => x.to[0]).sort()).toEqual(['alice@corp.example.test', 'dave@corp.example.test'])
    expect(smtp.mails.every((x) => x.secure && x.auth === 'robot:Mot-de-passe-SMTP-42' && x.from === 'it@corp.example.test')).toBe(true)
    expect(subjectOf(smtp.mails[0]!)).toBe('Votre compte pour le domaine new.example.test')
    const mailOf = (to: string) => smtp.mails.find((x) => x.to[0] === to)!
    pwAlice = pwIn(mailOf('alice@corp.example.test')); pwDave = pwIn(mailOf('dave@corp.example.test'))
    expect(pwAlice).toMatch(/^[A-Za-z2-9]{4}(-[A-Za-z2-9]{4}){3}$/); expect(pwDave).not.toBe(pwAlice)
    expect(decode(mailOf('alice@corp.example.test')).body).toContain('alice@new.example.test (ou NEWDOM\\alice)')
    expect(ntMatches('alice', pwAlice)).toBe('yes'); expect(ntMatches('dave', pwDave)).toBe('yes')
    for (const s of ['alice', 'dave']) { expect(tval(`(sAMAccountName=${s})`, 'userAccountControl')).toEqual(['512']); expect(tval(`(sAMAccountName=${s})`, 'pwdLastSet')).toEqual(['0']) }
    for (const s of ['carol', 'eve']) expect(tval(`(sAMAccountName=${s})`, 'userAccountControl')).toEqual(['514'])
    expect(existsSync(join(GEN, 'samba-in'))).toBe(false)   // liste des mots de passe effacée par root
    const w = (await waves()).waves.find((x: any) => x.id === pilote)
    expect(w.counts).toMatchObject({ total: 2, enabled: 2, signedIn: 0, mailed: 2, mailFailed: 0 })
  })
  it('mots de passe absents de la base, de l\'audit, du journal, des fichiers de la console et de l\'état publié', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const files = ['samba-waves.json', 'samba-import-plan.json'].map((f) => readFileSync(join(GEN, f), 'utf8')).join('') + readFileSync(join(RUN, 'samba-accounts.json'), 'utf8') + readFileSync(join(RUN, 'samba-result.json'), 'utf8')
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + b.log() + files + JSON.stringify(await waves())
    for (const pw of [pwAlice, pwDave]) expect(all).not.toContain(pw)
    expect((await rows("select action, detail from audit_log where action = 'samba_wave_activate'"))[0].detail).toMatchObject({ wave: 'Pilote', phase: 'done', total: 2, sent: 2, failed: 0 })
  })
  it('vague active : non modifiable, non supprimable, non réactivable', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const m = await waves()
    code(await admin.put(`/api/samba/migration/waves/${pilote}`, { name: 'Pilote', users: [acc(m, 'alice').id] }), 409, 'samba_wave_active')
    code(await admin.delete(`/api/samba/migration/waves/${pilote}`), 409, 'samba_wave_active')
    code(await admin.post(`/api/samba/migration/waves/${pilote}/activate`, { confirm: 'Pilote' }), 409, 'samba_wave_already_enabled')
  })
  it('renvoi : nouveau mot de passe, l\'ancien ne vaut plus ; seulement des membres', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const m = await waves()
    code(await admin.post(`/api/samba/migration/waves/${pilote}/resend`, { ids: [acc(m, 'eve').id] }), 409, 'samba_wave_unknown_user')
    smtp.mails.length = 0
    expect((await admin.post(`/api/samba/migration/waves/${pilote}/resend`, { ids: [acc(m, 'dave').id] })).status).toBe(200)
    await rootAfterDeposit(); expect(await jobDone()).toMatchObject({ kind: 'resend', phase: 'done', sent: 1 })
    expect(smtp.mails.map((x) => x.to[0])).toEqual(['dave@corp.example.test'])
    const pw2 = pwIn(smtp.mails[0]!)
    expect(pw2).not.toBe(pwDave); expect(ntMatches('dave', pw2)).toBe('yes'); expect(ntMatches('dave', pwDave)).toBe('no'); expect(ntMatches('alice', pwAlice)).toBe('yes')
  })
  it('échec d\'envoi : signalé, compte actif, renvoi proposé', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    const m = await waves()
    const r = await admin.post('/api/samba/migration/waves', { name: 'Vague 2', users: [acc(m, 'eve').id] }); expect(r.status, r.text).toBe(200)
    expect((await admin.put('/api/alerts/config', SMTP(smtpBad.port))).status).toBe(200)
    expect((await admin.post(`/api/samba/migration/waves/${r.json.id}/activate`, { confirm: 'Vague 2' })).status).toBe(200)
    await rootAfterDeposit(); expect(await jobDone()).toMatchObject({ phase: 'done', sent: 0, failed: 1 })
    const w = (await waves()).waves.find((x: any) => x.id === r.json.id)
    expect(w.counts).toMatchObject({ enabled: 1, mailed: 0, mailFailed: 1 })
    expect(w.users[0].mailState).toMatchObject({ ok: false })
    expect(tval('(sAMAccountName=eve)', 'userAccountControl')).toEqual(['512'])
    expect((await admin.put('/api/alerts/config', SMTP(smtp.port))).status).toBe(200)
  })
  it('désactivation (retour arrière) confirmée par le nom, puis suppression possible', async (ctx) => {
    if (!b.ready()) return ctx.skip()
    code(await admin.post(`/api/samba/migration/waves/${pilote}/deactivate`, { confirm: 'X' }), 400, 'samba_confirm_mismatch')
    expect((await admin.post(`/api/samba/migration/waves/${pilote}/deactivate`, { confirm: 'Pilote' })).status).toBe(200)
    await rootAfterDeposit(); expect(await jobDone()).toMatchObject({ kind: 'deactivate', phase: 'done', failed: 0 })
    for (const s of ['alice', 'dave']) expect(tval(`(sAMAccountName=${s})`, 'userAccountControl')).toEqual(['514'])
    expect(tval('(sAMAccountName=eve)', 'userAccountControl')).toEqual(['512'])   // autre vague : inchangée
    expect((await admin.delete(`/api/samba/migration/waves/${pilote}`)).status).toBe(200)
    const acts = (await rows("select action from audit_log where action like 'samba_wave_%'")).map((x: any) => x.action)
    for (const a of ['samba_wave_create', 'samba_wave_update', 'samba_wave_activate', 'samba_wave_resend', 'samba_wave_deactivate', 'samba_wave_delete']) expect(acts).toContain(a)
  })
  it('codes d\'erreur traduits', async () => {
    for (const lang of ['fr', 'en']) {
      const msgs = readFileSync(join(__dirname, `../app/i18n/${lang}.ts`), 'utf8')
      for (const c of ['samba_wave_unknown_user', 'samba_wave_user_taken', 'samba_wave_name_taken', 'samba_wave_active', 'samba_wave_smtp_missing', 'samba_wave_smtp_unencrypted',
        'samba_wave_smtp_unverified', 'samba_wave_mail_missing', 'samba_wave_already_enabled', 'samba_wave_resend_refused']) expect(msgs, `${lang} ${c}`).toContain(`"err.${c}"`)
    }
  })
})
