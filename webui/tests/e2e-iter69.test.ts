// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD « ancien domaine » avec VRAI Kerberos, VRAI script root, VRAI domaine cible) :
// B5.2 — point de bascule des postes. Le poste s'authentifie par un vrai jeton SPNEGO de son compte machine de l'ancien domaine ; refus sans
// bascule ouverte (route invisible), sans jeton, pour un poste hors vague ou un compte utilisateur ; préparation « juste à temps » par root :
// compte du poste créé dans le domaine cible, mot de passe de jonction à usage unique = hachage NT du domaine, jamais conservé ni journalisé ;
// correspondance ancien SID → nouveau SID pour les seuls utilisateurs repris ; nouvelle demande = nouveau mot de passe ; poste joint protégé ;
// bascule fermée ; vagues avec postes (inventaire de la source, membres uniques, verrou). Sans les prérequis du banc, la partie réelle est ignorée.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const PORT = 3499, BASE = `http://127.0.0.1:${PORT}`
const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const ROOT = resolve(__dirname, '../..'), TMP = mkdtempSync(join(tmpdir(), 'ddi-e69-')), LAB = join(TMP, 'lab')
const PCPW = 'Machine-Passw0rd-1!'
const ADM = 'administrator@lab.test', ADMPW = 'Passw0rd-Lab-1!', READER = 'svc-radius@lab.test', READPW = 'Passw0rd-svc-radius-1!'
const GEN = join(TMP, 'gen'), RUN = join(TMP, 'run'), STATE = join(TMP, 'state'), SDIR = join(STATE, 'samba'), TDB = join(SDIR, 'private/sam.ldb')
let srv: ChildProcess, db: pg.Client, srvLog = '', lab = false, target = false, CA = ''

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
  lab = l.status === 0; if (!lab) console.warn(`[e2e-iter69] AD réel ignoré (${l.status}) : ${(l.stderr || l.stdout).trim().split('\n').pop()}`)
  if (lab) {
    CA = readFileSync(join(LAB, 'private/tls/ca.pem'), 'utf8')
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
    // domaine cible réel, sans démon : root écrit dans la base locale
    const p = spawnSync(SAMBA_TOOL, ['domain', 'provision', `--targetdir=${SDIR}`, '--realm=new.example.test', '--domain=NEWDOM', '--server-role=dc', '--dns-backend=SAMBA_INTERNAL',
      '--adminpass=Kx7-Target-Passw0rd-9!', '--function-level=2016', '--option=ad dc functional level = 2016'], { encoding: 'utf8', timeout: 180000 })
    target = p.status === 0 && existsSync(TDB)
    if (!target) console.warn(`[e2e-iter69] domaine cible non créé : ${(p.stderr || p.stdout).trim().split('\n').pop()}`)
    else writeFileSync(join(SDIR, 'etc/ipnoria-samba.json'), JSON.stringify({ realm: 'new.example.test', netbios: 'NEWDOM', dc: 'dc1', address: '10.77.9.50', nets: [], level: '2016' }))
  }
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN,
    DDI_SAMBA_STATUS: join(RUN, 'samba-status.json'), DDI_SAMBA_RESULT: join(RUN, 'samba-result.json'), DDI_SAMBA_IMPORT_RESULT: join(RUN, 'samba-import.json'),
    DDI_SAMBA_ACCOUNTS: join(RUN, 'samba-accounts.json'), DDI_SAMBA_COMPUTERS: join(RUN, 'samba-computers.json'),
    DDI_ENROLL_GSS: join(TMP, 'gss-wrapper'), DDI_ENROLL_RCACHE: join(TMP, 'rcache') } })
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
afterAll(async () => { srv?.kill('SIGTERM'); spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'stop', LAB]); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

const SOURCE = () => ({ urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: CA })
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
  const r = await fetch(BASE + '/api/migrate/v1/machine', { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Negotiate ${token}` } : {}) }, body: JSON.stringify(body) })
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
const ntMatches = (sam: string, pw: string) => spawnSync(PY, ['-c', `
import ldb, sys
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.crypto import md4_hash_blob
lp = LoadParm(); lp.load(sys.argv[1])
db = SamDB(url=sys.argv[2], session_info=system_session(), lp=lp)
r = db.search(base=db.domain_dn(), scope=ldb.SCOPE_SUBTREE, expression='(sAMAccountName=%s)' % ldb.binary_encode(sys.argv[3]), attrs=['unicodePwd'])
print('yes' if len(r) and md4_hash_blob(sys.argv[4].encode('utf-16-le')) == bytes(r[0]['unicodePwd'][0]) else 'no')`, join(SDIR, 'etc/smb.conf'), TDB, sam, pw], { encoding: 'utf8' }).stdout.trim()
let wave = '', otp1 = '', aliceOld = '', aliceNew = ''
const real = () => lab && target

describe('vagues avec postes', () => {
  it('reprise, comptes et postes Windows de la source (serveurs et autres systèmes écartés)', async (ctx) => {
    if (!real()) return ctx.skip()
    rootRun('status')
    expect((await admin.put('/api/samba/migration/source', SOURCE())).status).toBe(200)
    const p = await admin.post('/api/samba/migration/import/preview', { password: READPW }); expect(p.status, p.text).toBe(200); rootRun()
    expect((await admin.post('/api/samba/migration/import/apply', { sha256: p.json.plan.sha256 })).status).toBe(200); rootRun()
    expect((await admin.post('/api/samba/migration/accounts/refresh', {})).status).toBe(200); rootRun()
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
    expect((await admin.put('/api/radius/directory', { urls: ['ldaps://dc1.lab.test'], baseDn: 'DC=lab,DC=test', bindDn: 'svc-radius@lab.test', bindPassword: READPW, tlsRejectUnauthorized: true, caPem: CA })).status).toBe(200)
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
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + srvLog + files + JSON.stringify(await waves())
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
