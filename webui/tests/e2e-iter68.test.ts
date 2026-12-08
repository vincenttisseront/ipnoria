// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD source, VRAI script root, VRAI domaine cible, faux serveur SMTP STARTTLS
// au certificat VÉRIFIÉ) : B5.1 — vagues d'activation, mot de passe temporaire envoyé par courriel. Comptes repris listés ; vagues (nom et
// membres uniques, membres inconnus refusés) ; prérequis : serveur d'envoi réglé, chiffré, certificat vérifié, adresse pour chaque membre ;
// confirmation par le nom ; activation : root pose le mot de passe (le hachage NT de la base est celui du mot de passe REÇU par courriel), compte
// actif, à changer ; un courriel par membre, rien pour les autres ; mots de passe absents de la base, de l'audit, du journal et des fichiers ;
// vague active non modifiable ; renvoi (nouveau mot de passe, l'ancien ne vaut plus) ; échec d'envoi signalé, compte actif, renvoi possible ;
// désactivation (retour arrière) puis suppression. Sans les prérequis de tests/samba-lab.sh, la partie réelle est ignorée.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import pg from 'pg'
import { decode, selfSigned, startFakeSmtp, subjectOf } from './helpers/fake-smtp'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const PORT = 3498, BASE = `http://127.0.0.1:${PORT}`
const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const ROOT = resolve(__dirname, '../..'), TMP = mkdtempSync(join(tmpdir(), 'ddi-e68-')), LAB = join(TMP, 'lab')
const ADM = 'administrator@lab.test', ADMPW = 'Passw0rd-Lab-1!', READER = 'svc-radius@lab.test', READPW = 'Passw0rd-svc-radius-1!'
const GEN = join(TMP, 'gen'), RUN = join(TMP, 'run'), STATE = join(TMP, 'state'), SDIR = join(STATE, 'samba'), TDB = join(SDIR, 'private/sam.ldb')
let srv: ChildProcess, db: pg.Client, srvLog = '', lab = false, target = false, CA = ''
let smtp: Awaited<ReturnType<typeof startFakeSmtp>>, smtpBad: Awaited<ReturnType<typeof startFakeSmtp>>

class Client {
  cookie = ''; csrf = ''
  async req(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = { cookie: this.cookie }
    if (body !== undefined) headers['content-type'] = 'application/json'
    if (method !== 'GET' && this.csrf) headers['x-csrf-token'] = this.csrf
    const r = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' })
    for (const c of r.headers.getSetCookie?.() ?? []) { const kv = c.split(';')[0]!; if (kv.startsWith('ddi_session=')) this.cookie = kv }
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* HTML */ }
    return { status: r.status, json, text }
  }
  get = (p: string) => this.req('GET', p); post = (p: string, b: unknown = {}) => this.req('POST', p, b); put = (p: string, b: unknown) => this.req('PUT', p, b); delete = (p: string) => this.req('DELETE', p)
  async login(u: string, p: string) { const r = await this.post('/api/auth/login', { username: u, password: p }); if (r.status === 200) this.csrf = r.json.csrf; return r }
}
const code = (r: { status: number; json: any; text?: string }, status: number, c: string) => expect([r.status, r.json?.data?.code], r.text).toEqual([status, c])
const admin = new Client(), viewer = new Client(), anon = new Client(), oper = new Client()
const until = async (fn: () => Promise<boolean>, ms = 30000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (await fn()) return } catch { /* pas encore */ } await new Promise((r) => setTimeout(r, 300)) } throw new Error('délai dépassé') }
const rows = async (q: string) => (await db.query(q)).rows
const PY = ['/usr/bin/python3.12', '/usr/bin/python3'].find((p) => spawnSync(p, ['-c', 'import ldb'], { encoding: 'utf8' }).status === 0) ?? 'python3'
const SAMBA_TOOL = spawnSync('sh', ['-c', 'command -v samba-tool'], { encoding: 'utf8' }).stdout.trim()
const st = (...a: string[]) => spawnSync(PY, [SAMBA_TOOL, ...a, `--configfile=${join(LAB, 'etc/smb.conf')}`], { encoding: 'utf8' })
const tls = { ...process.env, LDAPTLS_CACERT: join(LAB, 'private/tls/ca.pem') }
const ldapmodify = (ldif: string) => spawnSync('ldapmodify', ['-H', 'ldaps://dc1.lab.test', '-D', ADM, '-w', ADMPW], { input: ldif, encoding: 'utf8', env: tls })
/** Objets de la source modifiés depuis cet uSN (DN). */
const changedSince = (usn: string) => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', 'DC=lab,DC=test', `(uSNChanged>=${Number(usn) + 1})`, 'dn'], { encoding: 'utf8', env: tls }).stdout.split('\n').filter((l) => l.startsWith('dn: ')).map((l) => l.slice(4))
const highestUsn = () => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', '', '-s', 'base', 'highestCommittedUSN'], { encoding: 'utf8', env: tls }).stdout.match(/highestCommittedUSN: (\d+)/)?.[1]
/** Une valeur d'attribut dans le domaine cible (base locale, comme root). */
const tval = (filter: string, attr: string): string[] => {
  const out = spawnSync('ldbsearch', ['-H', TDB, filter, attr], { encoding: 'utf8' }).stdout.replace(/\n /g, '')
  return out.split('\n').filter((l) => l.startsWith(`${attr}:`)).map((l) => (l.startsWith(`${attr}:: `) ? Buffer.from(l.slice(attr.length + 3), 'base64').toString() : l.slice(attr.length + 2)))
}
const ROOTENV = { ...process.env, DDI_LIBDIR: join(ROOT, 'src/rootfs/usr/local/lib/ddibuntu'), DDI_GENERATED_DIR: GEN, DDI_RUN_DIR: RUN, DDI_STATE_DIR: STATE,
  DDI_SAMBA_RUNDIR: join(TMP, 'srun'), DDI_SAMBA_LOGDIR: join(TMP, 'slog'), DDI_SAMBA_SYSTEMCTL: join(TMP, 'bin/systemctl'), DDI_FW_BIN: join(TMP, 'bin/fw'),
  DDI_SAMBA_BIND_OPTS: join(TMP, 'named.conf.options'), DDI_CLUSTER_CONF: join(TMP, 'cluster.conf'), DDI_SAMBA_LOCK: join(TMP, 'lock'), DDI_SAMBA_PYTHON: PY,
  DDI_CONF_FILE: join(TMP, 'ddibuntu.conf'), DDI_SAMBA_HELPER_ROOTS: TMP }
/** Root traite la demande déposée par la console (comme l'unité .path le ferait). */
const rootRun = (...a: string[]) => spawnSync('bash', [join(ROOT, 'src/rootfs/usr/local/sbin/ddibuntu-samba'), ...(a.length ? a : ['request'])], { encoding: 'utf8', env: ROOTENV, timeout: 300000 })
const mig = async () => (await admin.get('/api/samba/migration')).json

beforeAll(async () => {
  for (const d of [GEN, RUN, STATE, join(TMP, 'bin'), join(TMP, 'srun'), join(TMP, 'slog')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(TMP, 'bin/systemctl'), '#!/bin/bash\nexit 1\n', { mode: 0o755 }); writeFileSync(join(TMP, 'bin/fw'), '#!/bin/bash\nexit 0\n', { mode: 0o755 })
  const l = spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'start', LAB], { encoding: 'utf8', timeout: 150000 })
  lab = l.status === 0; if (!lab) console.warn(`[e2e-iter68] AD réel ignoré (${l.status}) : ${(l.stderr || l.stdout).trim().split('\n').pop()}`)
  if (lab) {
    CA = readFileSync(join(LAB, 'private/tls/ca.pem'), 'utf8')
    st('ou', 'create', 'OU=Paris,DC=lab,DC=test')
    st('user', 'create', 'eve', 'Passw0rd-eve-1!', '--given-name=Eve', '--surname=Paris', '--userou=OU=Paris')
    for (const [cn, mail] of [['alice Test,CN=Users', 'alice@corp.example.test'], ['dave Test,CN=Users', 'dave@corp.example.test'], ['Eve Paris,OU=Paris', 'eve@corp.example.test']])
      ldapmodify(`dn: CN=${cn},DC=lab,DC=test\nchangetype: modify\nreplace: mail\nmail: ${mail}\n`)
    ldapmodify('dn: CN=carol Test,CN=Users,DC=lab,DC=test\nchangetype: modify\ndelete: mail\n')   // carol : aucune adresse (prérequis non rempli)
    // domaine cible réel, sans démon : root écrit dans la base locale
    const p = spawnSync(SAMBA_TOOL, ['domain', 'provision', `--targetdir=${SDIR}`, '--realm=new.example.test', '--domain=NEWDOM', '--server-role=dc', '--dns-backend=SAMBA_INTERNAL',
      '--adminpass=Kx7-Target-Passw0rd-9!', '--function-level=2016', '--option=ad dc functional level = 2016'], { encoding: 'utf8', timeout: 180000 })
    target = p.status === 0 && existsSync(TDB)
    if (!target) console.warn(`[e2e-iter68] domaine cible non créé : ${(p.stderr || p.stdout).trim().split('\n').pop()}`)
    else writeFileSync(join(SDIR, 'etc/ipnoria-samba.json'), JSON.stringify({ realm: 'new.example.test', netbios: 'NEWDOM', dc: 'dc1', address: '10.77.9.50', nets: [], level: '2016' }))
  }
  const auth = { user: 'robot', pass: 'Mot-de-passe-SMTP-42' }
  smtp = await startFakeSmtp({ starttls: true, auth }); smtpBad = await startFakeSmtp({ starttls: true, auth, refuseRcpt: 'eve@corp.example.test' })
  writeFileSync(join(TMP, 'smtp-ca.pem'), selfSigned().cert)
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN,
    DDI_SAMBA_STATUS: join(RUN, 'samba-status.json'), DDI_SAMBA_RESULT: join(RUN, 'samba-result.json'), DDI_SAMBA_IMPORT_RESULT: join(RUN, 'samba-import.json'),
    DDI_SAMBA_ACCOUNTS: join(RUN, 'samba-accounts.json'), NODE_EXTRA_CA_CERTS: join(TMP, 'smtp-ca.pem') } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  const su = await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })
  expect(su.status, `setup : ${su.text}\n${srvLog.slice(-1500)}`).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'lect', role: 'viewer', password: PW })).status).toBe(200)
  expect((await viewer.login('lect', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW })).status).toBe(200)
  expect((await oper.login('oper', PW)).status).toBe(200)
}, 420000)
afterAll(async () => { srv?.kill('SIGTERM'); await smtp?.close(); await smtpBad?.close(); spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'stop', LAB]); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

const SOURCE = () => ({ urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: CA })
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
/** Le hachage NT stocké par le domaine cible correspond-il à ce mot de passe ? (base locale, comme root) */
const ntMatches = (sam: string, pw: string) => spawnSync(PY, ['-c', `
import ldb, sys
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.crypto import md4_hash_blob
lp = LoadParm(); lp.load(sys.argv[1])
db = SamDB(url=sys.argv[2], session_info=system_session(), lp=lp)
r = db.search(base=db.domain_dn(), scope=ldb.SCOPE_SUBTREE, expression='(sAMAccountName=%s)' % ldb.binary_encode(sys.argv[3]), attrs=['unicodePwd'])
print('yes' if md4_hash_blob(sys.argv[4].encode('utf-16-le')) == bytes(r[0]['unicodePwd'][0]) else 'no')`, join(SDIR, 'etc/smb.conf'), TDB, sam, pw], { encoding: 'utf8' }).stdout.trim()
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
    if (!(lab && target)) return ctx.skip()
    rootRun('status')
    expect((await admin.put('/api/samba/migration/source', SOURCE())).status).toBe(200)
    const p = await admin.post('/api/samba/migration/import/preview', { password: READPW }); expect(p.status, p.text).toBe(200); rootRun()
    expect((await admin.post('/api/samba/migration/import/apply', { sha256: p.json.plan.sha256 })).status).toBe(200); rootRun()
    expect((await admin.post('/api/samba/migration/accounts/refresh', {})).status).toBe(200); rootRun()
    const m = await waves()
    expect(m.accounts.list.map((a: any) => a.sam).sort()).toEqual(['alice', 'carol', 'dave', 'eve', 'svc-radius'])
    expect(m.accounts.list.every((a: any) => !a.enabled && a.mustChange)).toBe(true)
    expect(acc(m, 'alice').mail).toBe('alice@corp.example.test'); expect(acc(m, 'carol').mail).toBe('')
  })
  it('création : membres connus, nom et membres uniques', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    const m = await waves(), id = (s: string) => acc(m, s).id
    code(await admin.post('/api/samba/migration/waves', { name: 'X', users: ['f'.repeat(32)] }), 409, 'samba_wave_unknown_user')
    const r = await admin.post('/api/samba/migration/waves', { name: 'Pilote', users: [id('alice'), id('carol')] }); expect(r.status, r.text).toBe(200); pilote = r.json.id
    code(await admin.post('/api/samba/migration/waves', { name: 'pilote', users: [id('dave')] }), 409, 'samba_wave_name_taken')
    code(await admin.post('/api/samba/migration/waves', { name: 'Autre', users: [id('alice')] }), 409, 'samba_wave_user_taken')
    code(await admin.post('/api/samba/migration/waves', { name: 'Autre', users: [id('dave'), id('dave')] }), 409, 'samba_wave_unknown_user')
  })
  it('prérequis : serveur d\'envoi réglé, chiffré, au certificat vérifié ; adresse pour chaque membre ; confirmation par le nom', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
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
    if (!(lab && target)) return ctx.skip()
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
    if (!(lab && target)) return ctx.skip()
    const files = ['samba-waves.json', 'samba-import-plan.json'].map((f) => readFileSync(join(GEN, f), 'utf8')).join('') + readFileSync(join(RUN, 'samba-accounts.json'), 'utf8') + readFileSync(join(RUN, 'samba-result.json'), 'utf8')
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + srvLog + files + JSON.stringify(await waves())
    for (const pw of [pwAlice, pwDave]) expect(all).not.toContain(pw)
    expect((await rows("select action, detail from audit_log where action = 'samba_wave_activate'"))[0].detail).toMatchObject({ wave: 'Pilote', phase: 'done', total: 2, sent: 2, failed: 0 })
  })
  it('vague active : non modifiable, non supprimable, non réactivable', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    const m = await waves()
    code(await admin.put(`/api/samba/migration/waves/${pilote}`, { name: 'Pilote', users: [acc(m, 'alice').id] }), 409, 'samba_wave_active')
    code(await admin.delete(`/api/samba/migration/waves/${pilote}`), 409, 'samba_wave_active')
    code(await admin.post(`/api/samba/migration/waves/${pilote}/activate`, { confirm: 'Pilote' }), 409, 'samba_wave_already_enabled')
  })
  it('renvoi : nouveau mot de passe, l\'ancien ne vaut plus ; seulement des membres', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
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
    if (!(lab && target)) return ctx.skip()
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
    if (!(lab && target)) return ctx.skip()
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
